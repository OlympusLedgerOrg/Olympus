// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::super::leaks::tests::pdf_with_resources;
use super::*;

const HELVETICA: &str = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
/// Two-byte codes: 1 reads as a space and is 250 wide, 2 and 3 are 600 wide.
const GLYPHS: &str = "<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 7 0 R \
                      /DescendantFonts 8 0 R >>";

/// A page with `content` in Helvetica (`/F1`), a composite font (`/F2`) and a font without
/// widths (`/F3`), plus one more object, number 11.
fn document(content: &str, extra: &str) -> Vec<u8> {
    let cmap = "1 begincodespacerange <0000> <FFFF> endcodespacerange \
                2 beginbfchar <0001> <0020> <0002> <0041> endbfchar";
    pdf_with_resources(
        "",
        "/Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 10 0 R >> >>",
        content.as_bytes(),
        &[
            HELVETICA.into(),
            GLYPHS.into(),
            format!("<< /Length {} >>\nstream\n{cmap}\nendstream", cmap.len()).into(),
            // As Word writes them: arrays that are objects of their own.
            "[<< /Type /Font /Subtype /CIDFontType2 /DW 9000 /W 9 0 R >>]".into(),
            "[1 [250 600 600]]".into(),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Unknown >>".into(),
            extra.into(),
        ],
    )
}

fn rewrite(content: &str) -> Result<String, Refusal> {
    let pages = read_document(&document(content, "null"))?;
    assert_eq!(pages.len(), 1);
    Ok(String::from_utf8(write_page(&pages[0].items)).unwrap())
}

fn line(body: &str) -> String {
    format!("BT\n/F1 12 Tf\n1 0 0 1 72 720 Tm\n{body}ET\n")
}

#[test]
fn a_line_has_one_form_however_it_was_drawn() {
    let written = line("[(Paid )] TJ\n[0] TJ\n[(Smith )] TJ\n[0] TJ\n[(today)] TJ\n");
    // `Paid` is 24.012 wide, `Smith` 30.672, a space 3.336.
    for source in [
        "/F1 12 Tf 72 720 Td (Paid Smith today) Tj",
        "/F1 12 Tf 72 720 Td [(Paid ) (Sm) 0 (ith ) (today)] TJ",
        "/F1 12 Tf 1 0 0 1 72 720 Tm (Paid ) Tj 27.348 0 Td (Smith ) Tj 34.008 0 Td (today) Tj",
        "/F1 12 Tf 14 TL 72 734 Td (Paid Smith today) '",
        "/F1 12 Tf 72 720 Td (Paid) Tj ( ) Tj ET BT /F1 12 Tf 99.348 720 Td (Smith today) Tj",
    ] {
        assert_eq!(
            rewrite(&format!("BT {source} ET")).unwrap(),
            written,
            "{source}"
        );
    }
    assert_eq!(rewrite(&written).unwrap(), written, "written again");
    // Without space glyphs the gap says how far the next word is.
    let apart = line("[(Paid)] TJ\n[-278] TJ\n[(Smith)] TJ\n");
    let source = "BT /F1 12 Tf 72 720 Td (Paid) Tj 27.348 0 Td (Smith) Tj ET";
    assert_eq!(rewrite(source).unwrap(), apart);
}

#[test]
fn the_stretch_of_a_line_stays_out_of_its_words() {
    let show = |text| rewrite(&format!("BT /F1 12 Tf 72 720 Td {text} ET")).unwrap();
    // Word spacing comes after the space, however many there are.
    let gap = |n| line(&format!("[(a )] TJ\n[{n}] TJ\n[(b)] TJ\n"));
    assert_eq!(show("6 Tw (a b) Tj"), gap(-500));
    assert_eq!(show("[(a ) -500 (b)] TJ"), gap(-500));
    assert_eq!(
        show("6 Tw (a  b) Tj"),
        line("[(a )] TJ\n[-500] TJ\n[( )] TJ\n[-500] TJ\n[(b)] TJ\n")
    );
    // LibreOffice sets half of it before the space.
    assert_eq!(
        show("[(a) -146 ( ) -149 (b)] TJ"),
        line("[(a)] TJ\n[-146] TJ\n[( )] TJ\n[-149] TJ\n[(b)] TJ\n")
    );
    assert_eq!(
        show("( a  b ) Tj"),
        line("[( a  )] TJ\n[0] TJ\n[(b )] TJ\n")
    );
}

#[test]
fn kerning_and_spacing_stay_inside_their_word() {
    let show = |text| rewrite(&format!("BT /F1 12 Tf 72 720 Td {text} ET")).unwrap();
    assert_eq!(show("[(S) 12 (mith)] TJ"), line("[(S) 12 (mith)] TJ\n"));
    // However wide, letter spacing makes no words; a move does.
    assert_eq!(show("6 Tc (ab) Tj"), line("[(a) -500 (b)] TJ\n"));
    assert_eq!(
        show("[(a) -500 (b)] TJ"),
        line("[(a)] TJ\n[-500] TJ\n[(b)] TJ\n")
    );
    assert_eq!(show(r"(\(a\\) Tj"), line("[(\\(a\\\\)] TJ\n"));
}

#[test]
fn a_wide_gap_or_another_baseline_starts_a_line() {
    let starts = |content: &str| {
        rewrite(&format!("BT /F1 10 Tf 72 720 Td {content} ET"))
            .unwrap()
            .matches("Tm")
            .count()
    };
    assert_eq!(starts("[(a) -1900 (b)] TJ"), 1);
    assert_eq!(starts("[(a) -2100 (b)] TJ"), 2);
    assert_eq!(starts("[(a) 900 (b)] TJ"), 1, "back over the letter");
    assert_eq!(starts("[(a) 1100 (b)] TJ"), 2);
    assert_eq!(starts("(a) Tj 6 3 Td (b) Tj"), 2);
}

#[test]
fn style_changes_stand_between_words_and_end_with_the_line() {
    assert_eq!(
        rewrite("BT /F1 12 Tf 72 720 Td (a) Tj 1 0 0 rg 3 Ts /F1 8 Tf (b) Tj 0 g ET 1 1 m")
            .unwrap(),
        line("[(a)] TJ\n[0] TJ\n1 0 0 rg\n/F1 8 Tf\n3 Ts\n[(b)] TJ\n0 Ts\n") + "0 g\n1 1 m\n"
    );
}

#[test]
fn everything_else_is_kept_and_ends_the_line() {
    let image = "BI /W 1 /H 1 ID \x01(Tj EI";
    assert_eq!(
        rewrite(&format!(
            "q  1 0 0 1 0 0 cm % note\n/F1 20 Tf 3 Tc BT 1 0 0 1 72 720 Tm /F1 12 Tf 0 Tc (a) Tj ET \
             5 5 9 1 re f {image} BT 78.672 720 Td (b) Tj ET Q BT 1 0 0 1 72 720 Tm (c) Tj ET"
        ))
        .unwrap_err()
        .to_string(),
        "page object 3 shows text in font /, which gives no usable widths",
        "`Q` takes the font back"
    );
    assert_eq!(
        rewrite(&format!(
            "q  1 w % note\n W n BT /F1 12 Tf 72 720 Td (a) Tj ET {image} Q"
        ))
        .unwrap(),
        format!("q  1 w % note\n W n\n{}{image} Q\n", line("[(a)] TJ\n"))
    );
}

#[test]
fn composite_codes_are_cut_after_the_mapped_space() {
    // Two letters are 12 wide.
    assert_eq!(
        rewrite("BT /F2 10 Tf 5 5 Td <000200030001> Tj 17 0 Td <00020003> Tj ET").unwrap(),
        "BT\n/F2 10 Tf\n1 0 0 1 5 5 Tm\n[<000200030001>] TJ\n[-250] TJ\n[<00020003>] TJ\nET\n"
    );
}

/// Every visible letter with its place on the page, size, stretch and rise.
fn letters(content: &str) -> Vec<(u8, [f32; 5])> {
    struct Letters<'c>(&'c [u8], Rc<FontMetrics>, Vec<(u8, [f32; 5])>);
    impl Walker for Letters<'_> {
        fn show(&mut self, state: &mut TextState<'_>, s: StrRef) -> Option<f32> {
            state.font = Some(Rc::clone(&self.1));
            let mut pen = 0.0;
            for (code, _) in decode_string_at(&self.0[s.cs..s.ce], s.kind) {
                let ([a, _, _, _, e, f], ctm) = (state.tm, state.ctm);
                let (x, y) = (ctm[0] * (e + pen * a) + ctm[4], ctm[3] * f + ctm[5]);
                if code != b' ' {
                    self.2.push((code, [x, y, state.size, state.th, state.ts]));
                }
                pen += state.advance(u32::from(code))?;
            }
            Some(pen)
        }
    }
    let metrics = font_metrics(HELVETICA.as_bytes(), &BTreeMap::new()).unwrap();
    let mut out = Letters(content.as_bytes(), Rc::new(metrics), Vec::new());
    assert!(walk(
        content.as_bytes(),
        &mut TextState::new(&PageFonts::new()),
        &mut out
    ));
    out.2
}

#[test]
fn no_letter_moves() {
    let content = "q .24 0 0 -.24 0 842.88 cm q 3.125 0 0 3.125 0 0 cm \
        BT /F1 16 Tf 1 0 0 -1 8 37 Tm 1.3 Tc 2.7 Tw (The parties agree that) Tj \
        20 TL (all) ' .5 .2 (words of a line) \" T* 0 Tc 0 Tw 85 Tz [(sq) 37.4 (ueezed) -900 (text)] TJ \
        100 Tz 4 Ts /F1 9 Tf (raised) Tj 0 Ts /F1 16 Tf ( and back) Tj 3 -22 TD (one) Tj \
        28.99913 0 Td (by) Tj 21.113 0 Td (one) Tj T* (end) Tj ET Q Q";
    let (before, after) = (letters(content), letters(&rewrite(content).unwrap()));
    assert_eq!(before.len(), 70);
    assert_eq!(before.len(), after.len());
    for (one, two) in before.iter().zip(&after) {
        assert_eq!(one.0, two.0);
        for (a, b) in one.1.iter().zip(two.1) {
            assert!((a - b).abs() < 0.01, "{one:?} is now {two:?}");
        }
    }
}

#[test]
fn what_cannot_be_cut_is_refused_by_name() {
    let form = |dict: &str, text: &str| {
        format!(
            "<< {dict} /Length {} >>\nstream\n{text}\nendstream",
            text.len()
        )
    };
    let page = "BT /F1 12 Tf (a) Tj ET";
    for (content, extra, expected) in [
        ("BT /F1 12 Tf 0 1 -1 0 72 720 Tm (a) Tj ET", "", "rotated"),
        (".7 .7 -.7 .7 0 0 cm BT /F1 12 Tf (a) Tj ET", "", "rotated"),
        ("BT /F1 12 Tf -1 0 0 1 72 720 Tm (a) Tj ET", "", "mirrored"),
        ("BT /F1 0 Tf (a) Tj ET", "", "rotated"),
        (
            "BT /F3 12 Tf (a) Tj ET",
            "",
            "font /F3, which gives no usable widths",
        ),
        (
            "BT /F9 12 Tf (a) Tj ET",
            "",
            "font /F9, which gives no usable widths",
        ),
        ("BT 7 Tr /F1 12 Tf (a) Tj ET", "", "clipping path"),
        (page, &form("/Subtype /Form", page), "form or pattern"),
        (page, &form("/PatternType 1", page), "form or pattern"),
        (
            page,
            &form("/Subtype /Form /Filter /LZWDecode", ""),
            "cannot be decoded",
        ),
        (
            page,
            "<< /Type /ExtGState /Font [5 0 R 9] >>",
            "graphics state",
        ),
    ] {
        let extra = if extra.is_empty() { "null" } else { extra };
        let refusal = read_document(&document(content, extra))
            .unwrap_err()
            .to_string();
        assert!(refusal.contains(expected), "{content}: {refusal}");
    }
    let harmless = form("/Subtype /Form", "0 0 5 5 re f BT () Tj ET");
    assert!(read_document(&document(page, &harmless)).is_ok());
}

#[test]
fn a_glyph_that_reads_as_a_space_is_kept() {
    // `/ToUnicode` says what to copy, not what is drawn, and a Type 3 font draws anything.
    let mapped = "/FirstChar 1 /Widths [600 600] /ToUnicode 7 0 R";
    let drawn = "<< /Type /Font /Subtype /Type3 /FontMatrix [.001 0 0 .001 0 0]";
    let cmap = "1 begincodespacerange <00> <FF> endcodespacerange \
                2 beginbfchar <01> <0020> <02> <0041> endbfchar";
    let bytes = pdf_with_resources(
        "",
        &format!("/Resources << /Font << /F1 {drawn} {mapped} >> >> >>"),
        b"BT /F1 10 Tf 5 5 Td (\\002\\001\\002) Tj ET",
        &[
            b"null".to_vec(),
            b"null".to_vec(),
            format!("<< /Length {} >>\nstream\n{cmap}\nendstream", cmap.len()).into(),
        ],
    );
    let pages = read_document(&bytes).unwrap();
    let written = String::from_utf8(write_page(&pages[0].items)).unwrap();
    assert!(
        written.contains("[(\\002\\001)] TJ\n[0] TJ\n[(\\002)] TJ"),
        "{written}"
    );
}

#[test]
fn a_long_font_name_is_refused_before_it_is_copied_per_word() {
    let name = "F".repeat(1_000_000);
    let content = format!("BT /{name} 9 Tf ({}) Tj ET", "a ".repeat(30_000));
    let page = format!("/Resources << /Font << /{name} 5 0 R >> >>");
    let document = pdf_with_resources("", &page, content.as_bytes(), &[HELVETICA.into()]);
    let start = Instant::now();
    assert!(matches!(
        read_document(&document),
        Err(Refusal::Document(SegmentError::TooMuchToCheck))
    ));
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

// ── Work limits ───────────────────────────────────────────────────────────────

/// Read `pages` pages (objects from 100,000 on) of a document made of `objects`, within
/// far less time than an unbounded read takes. Returns whether it was read.
fn reads(objects: Vec<(u32, String)>, pages: usize, page: &str) -> bool {
    let mut bodies: BTreeMap<u32, (u16, Vec<u8>)> = objects
        .into_iter()
        .map(|(id, body)| (id, (0, body.into_bytes())))
        .collect();
    for id in (100_000..).take(pages) {
        bodies.insert(id, (0, format!("<< /Type /Page {page} >>").into_bytes()));
    }
    let start = Instant::now();
    let result = read_objects(&bodies);
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
    if let Err(refusal) = &result {
        assert!(
            matches!(
                refusal,
                Refusal::Document(
                    SegmentError::TooMuchToCheck | SegmentError::TooManySegments { .. }
                )
            ),
            "{refusal}"
        );
    }
    result.is_ok()
}

fn stream(data: &str) -> String {
    format!("<< /Length {} >>\nstream\n{data}\nendstream", data.len())
}

const SHARED: &str = "/Contents 3 0 R /Resources << /Font 6 0 R >>";

#[test]
fn pages_that_share_everything_are_read_once_or_refused() {
    let read = |content: &str, (id, object): (u32, String), pages: usize, page: &str| {
        let fonts = (6, "<< /F1 5 0 R >>".to_owned());
        let content = (3, stream(content));
        let objects = vec![content, (5, HELVETICA.to_owned()), fonts, (id, object)];
        reads(objects, pages, page)
    };
    let text = |words: &str| format!("BT /F1 9 Tf ({words}) Tj ET");
    let none = || (4, "null".to_owned());
    assert!(read(&text("a b"), none(), 10_000, SHARED));
    assert!(!read(&text(&"a ".repeat(500)), none(), 10_000, SHARED));
    // One word, but a long one, and a long stream without words.
    assert!(!read(&text(&"a".repeat(100_000)), none(), 1000, SHARED));
    assert!(!read(
        &"0 0 5 5 re f ".repeat(50_000),
        none(),
        10_000,
        SHARED
    ));
    // Kerning between all letters is written longer than it was read.
    let kerned = format!("BT /F1 9 Tf [{}] TJ ET", "(a)-99".repeat(16_000));
    assert!(read(&kerned, none(), 200, SHARED));
    assert!(!read(&kerned, none(), 560, SHARED));
    // One long list of streams, even empty ones, and large resources.
    let list = (4, format!("[{}]", "3 0 R ".repeat(20_000)));
    let page = "/Contents 4 0 R /Resources << /Font 6 0 R >>";
    assert!(!read("", list, 10_000, page));
    let junk = (
        6,
        format!("<< /Junk ({}) /F1 5 0 R >>", "x".repeat(1_000_000)),
    );
    assert!(read(&text("a"), junk, 10_000, SHARED));
}

#[test]
fn fonts_that_multiply_work_are_refused() {
    let document = |count: usize, widths: &str| {
        let mut show = String::from("BT ");
        let mut names = String::from("<< ");
        let mut objects = vec![(7, widths.to_owned())];
        for i in 0..count {
            show += &format!("/G{i} 9 Tf <0002> Tj ");
            names += &format!("/G{i} {} 0 R ", 1000 + i);
            objects.push((
                1000 + i as u32,
                "<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /DescendantFonts \
                 [<< /Subtype /CIDFontType2 /W 7 0 R >>] >>"
                    .to_owned(),
            ));
        }
        objects.extend([(3, stream(&(show + "ET"))), (6, names + ">>")]);
        objects
    };
    // Twelve bytes that name 65,536 widths.
    assert!(reads(document(20, "[0 65535 500]"), 1, SHARED));
    assert!(!reads(document(1000, "[0 65535 500]"), 1, SHARED));
}

#[test]
fn a_content_stream_of_one_kind_of_token_is_refused() {
    let read = |content: String| reads(vec![(3, stream(&content))], 1, SHARED);
    assert!(!read("1 ".repeat(2_000_000)));
    assert!(!read(format!("[{}] TJ", "1 ".repeat(2_000_000))));
    assert!(!read("[ ".repeat(2_000_000)));
    assert!(!read("[".repeat(100_000) + &"]".repeat(100_000) + " TJ"));
    assert!(!read("q ".repeat(2_000_000)));
    assert!(!read(format!("({}) Tj", "a".repeat(2_000_000))));
}
