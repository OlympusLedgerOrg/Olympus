// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Finds copies of redacted words in text the redaction cannot change.
//!
//! Shared by the word-level segmenters: `pdf_textrun_leaks` (document metadata,
//! `/ActualText`, annotations) and `xml_word` (attributes, comments). Each one
//! decides what counts as a copy's place and what a word says; the comparison is
//! the same.
//!
//! A match starts and ends at token edges in the copy. Case, accents, and the
//! spaces and punctuation between tokens are ignored, so `JaneSmith` matches
//! `Jane Smith` and `JOSÉ` matches `jose`.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use super::SegmentError;

/// Text to look for, as [`tokens`] joined without separators, and the redacted
/// segments it stands for.
pub(super) type Needles = BTreeMap<String, BTreeSet<u32>>;

/// Steps one check of a document may take: about one per character it reads, once for
/// every font the character may be shown in. A document at the segment cap (65,536)
/// whose words are whole lines of 90 letters needs 12 million.
const MAX_WORK: usize = 1 << 24;

/// The check needs more than [`MAX_WORK`] steps. The redaction is refused: a check that
/// stopped halfway would not have found what is left.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooMuchWork;

impl From<TooMuchWork> for SegmentError {
    fn from(_: TooMuchWork) -> Self {
        Self::TooMuchToCheck
    }
}

/// The steps a check has left.
pub(super) struct Work(usize);

impl Default for Work {
    fn default() -> Self {
        Self(MAX_WORK)
    }
}

impl Work {
    pub(super) fn charge(&mut self, steps: usize) -> Result<(), TooMuchWork> {
        self.0 = self.0.checked_sub(steps).ok_or(TooMuchWork)?;
        Ok(())
    }
}

/// Most neighbouring tokens of a copy that are joined to match one needle.
const MAX_JOINED_TOKENS: usize = 64;

/// `c` as it is compared: lower case, without its accent, ligatures spelled
/// out. Empty for a character that only marks its neighbour (a combining accent,
/// a soft hyphen, a zero-width joiner), so `e` + U+0301 compares equal to `é`.
fn fold(c: char) -> String {
    let base = match c {
        '\u{300}'..='\u{36f}' | '\u{ad}' | '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}' => {
            return String::new()
        }
        '\u{fb00}' => "ff",
        '\u{fb01}' => "fi",
        '\u{fb02}' => "fl",
        '\u{fb03}' => "ffi",
        '\u{fb04}' => "ffl",
        '\u{fb05}' | '\u{fb06}' => "st",
        'ß' | 'ẞ' => "ss",
        'æ' | 'Æ' => "ae",
        'œ' | 'Œ' => "oe",
        'à'..='å' | 'À'..='Å' | 'ā' | 'Ā' | 'ă' | 'Ă' | 'ą' | 'Ą' => "a",
        'ç' | 'Ç' | 'ć' | 'Ć' | 'ĉ' | 'Ĉ' | 'ċ' | 'Ċ' | 'č' | 'Č' => "c",
        'ď' | 'Ď' | 'đ' | 'Đ' => "d",
        'è'..='ë' | 'È'..='Ë' | 'ē' | 'Ē' | 'ĕ' | 'Ĕ' | 'ė' | 'Ė' | 'ę' | 'Ę' | 'ě' | 'Ě' => {
            "e"
        }
        'ĝ' | 'Ĝ' | 'ğ' | 'Ğ' | 'ġ' | 'Ġ' | 'ģ' | 'Ģ' => "g",
        'ĥ' | 'Ĥ' | 'ħ' | 'Ħ' => "h",
        'ì'..='ï' | 'Ì'..='Ï' | 'ĩ' | 'Ĩ' | 'ī' | 'Ī' | 'ĭ' | 'Ĭ' | 'į' | 'Į' | 'İ' | 'ı' => {
            "i"
        }
        'ĵ' | 'Ĵ' => "j",
        'ķ' | 'Ķ' => "k",
        'ĺ' | 'Ĺ' | 'ļ' | 'Ļ' | 'ľ' | 'Ľ' | 'ł' | 'Ł' => "l",
        'ñ' | 'Ñ' | 'ń' | 'Ń' | 'ņ' | 'Ņ' | 'ň' | 'Ň' => "n",
        'ò'..='ö' | 'Ò'..='Ö' | 'ø' | 'Ø' | 'ō' | 'Ō' | 'ŏ' | 'Ŏ' | 'ő' | 'Ő' => "o",
        'ŕ' | 'Ŕ' | 'ŗ' | 'Ŗ' | 'ř' | 'Ř' => "r",
        'ś' | 'Ś' | 'ŝ' | 'Ŝ' | 'ş' | 'Ş' | 'š' | 'Š' | 'ș' | 'Ș' => "s",
        'ţ' | 'Ţ' | 'ť' | 'Ť' | 'ț' | 'Ț' => "t",
        'ù'..='ü'
        | 'Ù'..='Ü'
        | 'ũ'
        | 'Ũ'
        | 'ū'
        | 'Ū'
        | 'ŭ'
        | 'Ŭ'
        | 'ů'
        | 'Ů'
        | 'ű'
        | 'Ű'
        | 'ų'
        | 'Ų' => "u",
        'ŵ' | 'Ŵ' => "w",
        'ý' | 'Ý' | 'ÿ' | 'Ÿ' | 'ŷ' | 'Ŷ' => "y",
        'ź' | 'Ź' | 'ż' | 'Ż' | 'ž' | 'Ž' => "z",
        _ => return c.to_lowercase().collect(),
    };
    base.to_owned()
}

/// Folded runs of letters and digits.
pub(super) fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for_each_token(text, |token| out.push(token.to_owned()));
    out
}

fn for_each_token(text: &str, mut visit: impl FnMut(&str)) {
    let mut token = String::new();
    for c in text.chars() {
        // Most text: as below, without a string for every character.
        if c.is_ascii_alphanumeric() {
            token.push(c.to_ascii_lowercase());
            continue;
        }
        let folded = fold(c);
        if folded.is_empty() {
            continue; // marks its neighbour: does not end the token
        }
        if c.is_alphanumeric() {
            token.push_str(&folded);
        } else if !token.is_empty() {
            visit(&token);
            token.clear();
        }
    }
    if !token.is_empty() {
        visit(&token);
    }
}

/// The tokens of every place a copy can be, each with the place it came from (an
/// object number or a line).
#[derive(Default)]
pub(super) struct CopyIndex {
    /// Every token, end to end: a document can have tens of millions of them.
    text: String,
    /// Where each token ends in `text`, and its place.
    tokens: Vec<(usize, u32)>,
}

impl CopyIndex {
    pub(super) fn add(&mut self, place: u32, text: &str) {
        for_each_token(text, |token| {
            self.text.push_str(token);
            self.tokens.push((self.text.len(), place));
        });
    }

    pub(super) fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Redacted segment → the first place holding a copy of its text.
    pub(super) fn find(&self, needles: &Needles) -> Result<BTreeMap<u32, u32>, TooMuchWork> {
        let mut found = BTreeMap::new();
        let mut work = Work::default();
        let mut from = 0usize;
        for (start, &(first_end, place)) in self.tokens.iter().enumerate() {
            let begin = std::mem::replace(&mut from, first_end);
            for (joins, &(end, at)) in self.tokens[start..]
                .iter()
                .take(MAX_JOINED_TOKENS)
                .enumerate()
            {
                if at != place {
                    break;
                }
                // Few tokens start a hidden word, so few are joined to the next.
                work.charge(joins.min(1))?;
                let joined = &self.text[begin..end];
                // The first needle not before `joined` is the only one that can
                // equal it, and starts with it if any needle does.
                let next = needles
                    .range::<str, _>((Bound::Included(joined), Bound::Unbounded))
                    .next();
                match next {
                    Some((needle, segments)) if *needle == joined => {
                        for &segment in segments {
                            found.entry(segment).or_insert(place);
                        }
                    }
                    Some((needle, _)) if needle.starts_with(joined) => {}
                    _ => break,
                }
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accents_and_ligatures_do_not_hide_a_copy() {
        assert_eq!(tokens("Jos\u{e9} O\u{fb03}ce"), ["jose", "office"]);
        assert_eq!(tokens("Jose\u{301} of\u{ad}fice"), ["jose", "office"]);
        assert_eq!(tokens("Straße-Łódź"), ["strasse", "lodz"]);
    }

    #[test]
    fn a_match_covers_whole_tokens_of_one_place() {
        let mut index = CopyIndex::default();
        index.add(1, "Jane");
        index.add(2, "Doe-Smith, Janet");
        let find = |text: &str| {
            index
                .find(&Needles::from([(text.to_owned(), BTreeSet::from([9]))]))
                .unwrap()
                .get(&9)
                .copied()
        };
        assert_eq!(find("jane"), Some(1));
        assert_eq!(find("doesmith"), Some(2), "joined across punctuation");
        assert_eq!(find("janedoe"), None, "two places are not one copy");
        assert_eq!(find("jan"), None, "part of a token");
        assert_eq!(find("esmith"), None, "starts inside a token");
    }

    #[test]
    fn a_longer_needle_is_found_after_a_shorter_one() {
        let mut index = CopyIndex::default();
        index.add(1, "Jane Smith");
        let needles = Needles::from([
            ("jane".to_owned(), BTreeSet::from([0])),
            ("janesmith".to_owned(), BTreeSet::from([1])),
        ]);
        assert_eq!(index.find(&needles), Ok(BTreeMap::from([(0, 1), (1, 1)])));
    }

    #[test]
    fn joining_tokens_is_bounded() {
        // Every token starts the needle, and 64 of them make it.
        let needles = Needles::from([("a".repeat(MAX_JOINED_TOKENS), BTreeSet::from([0]))]);
        let find = |tokens: usize| {
            let mut index = CopyIndex::default();
            index.add(7, &"a ".repeat(tokens));
            index.find(&needles)
        };
        assert_eq!(find(1000), Ok(BTreeMap::from([(0, 7)])));
        assert_eq!(find(MAX_WORK / 32), Err(TooMuchWork));
    }
}
