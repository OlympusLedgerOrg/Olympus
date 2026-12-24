// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Redacted words whose width can still be measured (threat model T4b).
//!
//! The artifact keeps every coordinate of the original. Where the PDF places the text
//! after a hidden word by itself, the distance between the two shows how wide the
//! hidden word was. `pdf-textrun` commits those coordinates, so this cannot be undone
//! here: the person redacting is told instead.
//!
//! **A hint, not a guarantee.** Not found: a word whose font gives no widths, text
//! that does not run left to right on the displayed page, and what the word spaces of
//! a justified line or the start of a centred one give away.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::{content_objects, logical_objects, show_string_groups, ContentObj};
use crate::zk::pdf_word_boxes::PageWalk;
use crate::zk::segment::{SegmentError, MAX_INFLATE};

/// Text placed in one go: nothing moves the pen inside it, so replacing a word in it
/// moves the rest along.
#[derive(Clone, Copy)]
struct Run {
    id: usize,
    left: f32,
    right: f32,
    baseline: f32,
    height: f32,
}

/// The run of every word, by segment id.
fn runs(objs: &[ContentObj]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut run = 0usize;
    for co in objs {
        let base = out.len();
        out.resize(base + co.words.len(), 0);
        for line in show_string_groups(&co.content).chunk_by(|_, next| next.continues) {
            run += 1;
            for &(start, end, _) in line.iter().flat_map(|group| &group.strings) {
                let first = co.words.partition_point(|&(_, e, _)| e <= start);
                for (index, _) in (first..).zip(co.words[first..].iter().take_while(|w| w.0 < end))
                {
                    out[base + index] = run;
                }
            }
        }
    }
    out
}

/// The words in `redacted` with separately placed text right after them.
pub(crate) fn measurable_words(
    bytes: &[u8],
    redacted: &HashSet<u32>,
) -> Result<BTreeSet<u32>, SegmentError> {
    let bodies = logical_objects(bytes)?;
    let mut remaining = MAX_INFLATE;
    let objs = content_objects(&bodies, &mut remaining);
    let run_of = runs(&objs);
    let mut walk = PageWalk::new(&bodies, &objs);

    let mut out = BTreeSet::new();
    for page in walk.pages_of(redacted) {
        let Some(page) = walk.words(page) else {
            continue;
        };
        let mut by_run: HashMap<usize, Run> = HashMap::new();
        let mut hidden: Vec<(usize, u32)> = Vec::new();
        for word in &page.words {
            let Some(&id) = run_of.get(word.segment_id as usize) else {
                continue;
            };
            if redacted.contains(&word.segment_id) {
                hidden.push((id, word.segment_id));
            }
            let run = by_run.entry(id).or_insert(Run {
                id,
                left: word.x,
                right: word.x + word.w,
                baseline: word.y,
                height: word.h,
            });
            run.left = run.left.min(word.x);
            run.right = run.right.max(word.x + word.w);
            run.height = run.height.max(word.h);
        }
        let followed = runs_with_a_neighbour(by_run.into_values().collect());
        out.extend(
            hidden
                .into_iter()
                .filter(|(run, _)| followed.contains(run))
                .map(|(_, word)| word),
        );
    }
    Ok(out)
}

/// The runs with another run on the same baseline that starts within one font size of
/// their end. A wider gap is a tab stop or a table column, whose place does not depend
/// on the word.
fn runs_with_a_neighbour(mut runs: Vec<Run>) -> HashSet<usize> {
    runs.sort_by(|a, b| a.baseline.total_cmp(&b.baseline));
    let mut out = HashSet::new();
    for line in runs.chunk_by_mut(|a, b| b.baseline - a.baseline <= a.height * 0.25) {
        line.sort_by(|a, b| a.left.total_cmp(&b.left));
        for pair in line.windows(2) {
            if pair[1].left > pair[0].left && pair[1].left - pair[0].right <= pair[0].height {
                out.insert(pair[0].id);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::leaks::tests::pdf_with_resources;
    use super::*;

    /// The words, by number, that can be measured when `redacted` are hidden.
    fn measurable(content: &str, redacted: &[u32]) -> Vec<u32> {
        let doc = pdf_with_resources(
            "",
            "/Resources << /Font << /F1 5 0 R >> >>",
            format!("BT /F1 12 Tf 72 720 Td {content} ET").as_bytes(),
            &[b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec()],
        );
        measurable_words(&doc, &redacted.iter().copied().collect())
            .unwrap()
            .into_iter()
            .collect()
    }

    #[test]
    fn separately_placed_text_after_a_word_measures_it() {
        // `Smith` is 30.7 wide; `today` starts 34 after it does.
        let line = "(Paid) Tj 30 0 Td (Smith) Tj 34 0 Td (today) Tj";
        assert_eq!(measurable(line, &[1]), vec![1]);
        assert_eq!(
            measurable(line, &[0, 1, 2]),
            vec![0, 1],
            "the last has none"
        );
    }

    #[test]
    fn a_word_inside_placed_text_is_measured_with_it() {
        // The three words are 81.4 wide together.
        let line = "(Paid Smith now) Tj 90 0 Td (again) Tj";
        assert_eq!(measurable(line, &[1]), vec![1]);
    }

    #[test]
    fn text_that_moves_along_is_not_a_measure() {
        assert!(measurable("(Paid Smith today) Tj", &[1]).is_empty());
        assert!(measurable("(Paid ) Tj (Smith ) Tj (today) Tj", &[1]).is_empty());
        assert!(measurable("[(Paid ) -20 (Smith ) 15 (today)] TJ", &[1]).is_empty());
    }

    #[test]
    fn another_line_or_column_is_not_a_measure() {
        assert!(measurable("(Smith) Tj 0 -14 Td (today) Tj", &[0]).is_empty());
        assert!(measurable("(Smith) Tj 34 -14 Td (today) Tj", &[0]).is_empty());
        assert!(measurable("(Smith) Tj 200 0 Td (50.00) Tj", &[0]).is_empty());
    }

    #[test]
    fn the_order_of_drawing_does_not_matter() {
        let line = "34 0 Td (today) Tj -34 0 Td (Smith) Tj";
        assert_eq!(measurable(line, &[1]), vec![1]);
    }

    #[test]
    fn letters_placed_one_by_one_are_measurable() {
        let line = "(S) Tj 8 0 Td (m) Tj 10 0 Td (i) Tj 2.7 0 Td (t) Tj 3.3 0 Td (h) Tj";
        assert_eq!(measurable(line, &[0, 1, 2, 3, 4]), vec![0, 1, 2, 3]);
    }
}
