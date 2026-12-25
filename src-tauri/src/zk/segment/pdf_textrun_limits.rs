// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Small PDFs that once kept the checks on a redaction busy for minutes, or took
//! gigabytes. Each must be answered soon, or refused as [`TooMuchWork`].

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use super::leaks::redacted_text_leaks;
use super::letters::words_with_unshared_letters;
use super::{content_objects, MAX_INFLATE};
use crate::zk::segment::text_copies::TooMuchWork;

/// Far more than a check needs (well under a second for most of these) and far less
/// than each document took before.
const LIMIT: Duration = Duration::from_secs(30);

const FONT: &str = "<< /Type /Font /Subtype /Type1 >>";

fn stream(data: &str) -> String {
    format!("<< /Length {} >>\nstream\n{data}\nendstream", data.len())
}

fn repeat(n: usize, item: impl Fn(usize) -> String) -> String {
    (0..n).map(item).collect()
}

/// Check a document made of `objects` and `pages` pages (objects from 10 on), with the
/// words `hidden` selects hidden. Returns whether both checks finished.
fn finishes(
    objects: &[(u32, String)],
    pages: usize,
    page: &str,
    hidden: impl Fn(u32) -> bool,
) -> bool {
    // Something for a copy to be found in.
    let mut bodies = BTreeMap::from([(1, (0, b"<< /Title (nothing here) >>".to_vec()))]);
    for (id, body) in objects {
        bodies.insert(*id, (0, body.clone().into_bytes()));
    }
    for id in (10..).take(pages) {
        bodies.insert(id, (0, format!("<< /Type /Page {page} >>").into_bytes()));
    }
    let mut remaining = MAX_INFLATE;
    let objs = content_objects(&bodies, &mut remaining);
    let words: usize = objs.iter().map(|co| co.words.len()).sum();
    let redacted: HashSet<u32> = (0..words as u32).filter(|&id| hidden(id)).collect();
    assert!(!redacted.is_empty());

    let start = Instant::now();
    let copies = redacted_text_leaks(&objs, &bodies, &redacted, &mut remaining).map(|_| ());
    let letters = words_with_unshared_letters(&objs, &bodies, &redacted, &mut remaining);
    assert!(start.elapsed() < LIMIT, "took {:?}", start.elapsed());
    [copies, letters.map(|_| ())]
        .iter()
        .all(|check| check != &Err(TooMuchWork))
}

#[test]
fn pages_that_share_one_text_in_different_fonts() {
    for (size, expected) in [(100, true), (4000, false)] {
        let words = repeat(size, |i| format!("(w{i}) Tj "));
        let text = stream(&format!("BT /F1 9 Tf {words} ET"));
        let page = "/Contents 3 0 R /Resources << /Font << /F1 \
                    << /Type /Font /Subtype /Type3 >> >> >>";
        assert_eq!(finishes(&[(3, text)], size, page, |id| id > 0), expected);
        // The rest of the text in one font, but still read once per page.
        let text = stream(&format!("BT /F1 9 Tf (x) Tj /F2 9 Tf {words} ET"));
        let page = format!("/Contents 3 0 R /Resources << /Font << /F2 5 0 R /F1 {FONT} >> >>");
        let objects = [(3, text), (5, FONT.to_owned())];
        assert_eq!(finishes(&objects, size, &page, |id| id > 0), expected);
    }
}

#[test]
fn pages_that_share_large_resources() {
    let text = stream("BT /F1 9 Tf (one) Tj (two) Tj ET");
    let junk = "x".repeat(1_000_000);
    // By reference, through the page tree, and as a `/Font` dictionary.
    for (page, shared) in [
        (
            "/Contents 3 0 R /Resources 6 0 R",
            format!("<< /Junk ({junk}) /Font << /F1 5 0 R >> >>"),
        ),
        (
            "/Contents 3 0 R /Parent 6 0 R",
            format!("<< /Junk ({junk}) /Resources << /Font << /F1 5 0 R >> >> >>"),
        ),
        (
            "/Contents 3 0 R /Resources << /Font 6 0 R >>",
            format!("<< /Junk ({junk}) /F1 5 0 R >>"),
        ),
    ] {
        let objects = [(3, text.clone()), (5, FONT.to_owned()), (6, shared)];
        assert!(finishes(&objects, 20_000, page, |id| id == 0), "{page}");
    }
}

#[test]
fn pages_that_share_one_long_content_list() {
    let text = stream("BT /F1 9 Tf (one) Tj (two) Tj ET");
    let list = format!("[{}]", repeat(20_000, |_| "3 0 R ".to_owned()));
    let page = "/Contents 6 0 R /Resources << /Font << /F1 5 0 R >> >>";
    let objects = [(3, text), (5, FONT.to_owned()), (6, list)];
    assert!(finishes(&objects, 20_000, page, |id| id == 0));
}

#[test]
fn many_names_and_fonts_over_shared_dictionaries() {
    let page = "/Contents 3 0 R /Resources << /Font 6 0 R >>";
    let text = |n| {
        let words = repeat(n, |i| format!("/G{i} 9 Tf (w) Tj "));
        stream(&format!("BT {words} ET"))
    };
    // Every name is looked up in one long list.
    let names = |n| format!("<< {} >>", repeat(n, |i| format!("/G{i} 5 0 R ")));
    for (n, expected) in [(500, true), (30_000, false)] {
        let objects = [(3, text(n)), (5, FONT.to_owned()), (6, names(n))];
        assert_eq!(finishes(&objects, 1, page, |id| id > 0), expected);
    }
    // Every font reads one long encoding.
    for (n, expected) in [(50, true), (20_000, false)] {
        let fonts = repeat(n, |i| {
            format!("/G{i} << /Type /Font /Subtype /Type1 /Encoding 7 0 R >> ")
        });
        let encoding = format!("<< /Differences [1 {}] >>", "/a".repeat(200_000));
        let objects = [(3, text(n)), (6, format!("<< {fonts} >>")), (7, encoding)];
        assert_eq!(finishes(&objects, 1, page, |id| id > 0), expected);
    }
}

#[test]
fn character_maps_that_multiply_work() {
    let page = "/Contents 3 0 R /Resources << /Font << /F1 5 0 R >> >>";
    let font = "<< /Type /Font /Subtype /Type0 /Encoding /X /ToUnicode 7 0 R >>";
    // Every code is compared with every range.
    let ranges = repeat(40_000, |i| {
        let code = 0x8000_0000u32 + i as u32;
        format!("<{code:08X}> <{code:08X}> ")
    });
    let map = format!(
        "1 begincodespacerange {ranges} endcodespacerange \
         1 beginbfrange <0000> <FFFF> <0000> endbfrange"
    );
    for (codes, expected) in [(500, true), (200_000, false)] {
        let text = format!("BT /F1 9 Tf <{}> Tj <0042> Tj ET", "0041".repeat(codes));
        let objects = [(3, stream(&text)), (5, font.into()), (7, stream(&map))];
        assert_eq!(finishes(&objects, 1, page, |id| id == 0), expected);
    }
    // One code stands for a long text: up to 512 bytes it is read, past them it is not.
    for (units, codes, expected) in [
        (256, 100, true),
        (256, 200_000, false),
        (100_000, 200_000, true),
    ] {
        let map = format!(
            "1 begincodespacerange <0000> <FFFF> endcodespacerange \
             1 beginbfchar <0041> <{}> endbfchar",
            "0041".repeat(units)
        );
        let text = format!("BT /F1 9 Tf <{}> Tj <0042> Tj ET", "0041".repeat(codes));
        let objects = [(3, stream(&text)), (5, font.into()), (7, stream(&map))];
        assert_eq!(
            finishes(&objects, 1, page, |id| id == 0),
            expected,
            "{units}"
        );
    }
}
