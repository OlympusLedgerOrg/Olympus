// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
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
    let written = line("[(Paid )] TJ\n[0 0] TJ\n[(Smith )] TJ\n[0 0] TJ\n[(today)] TJ\n");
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
}

#[test]
fn the_base_of_a_gap_stands_for_a_space_no_glyph_makes() {
    let gap = |text: &str| {
        let written = rewrite(&format!("BT /F1 12 Tf 72 720 Td [{text}] TJ ET")).unwrap();
        assert_eq!(rewrite(&written).unwrap(), written, "written again");
        let gap = written.split("TJ\n").nth(1).unwrap().trim().to_owned();
        assert!(gap.starts_with('['), "{written}");
        gap
    };
    assert_eq!(gap("(a) -278 (b)"), "[-278 0]");
    assert_eq!(gap("(a) -300 (b)"), "[-278 -22]");
    assert_eq!(gap("(a) -160 (b)"), "[-278 118]");
    // A space glyph on either side makes the space.
    assert_eq!(gap("(a ) -300 (b)"), "[0 -300]");
    assert_eq!(gap("(a) -300 ( )"), "[0 -300]");
    // Another style makes a word of its own, however close. 0.08 em is no space yet.
    for (number, gap) in [(-80, "[0 -80]"), (-81, "[-278 197]"), (200, "[0 200]")] {
        let source = format!("BT /F1 10 Tf 72 720 Td [(a) {number}] TJ 1 Ts (b) Tj ET");
        let written = rewrite(&source).unwrap();
        assert!(written.contains(gap), "{number}: {written}");
    }
}

#[test]
fn the_stretch_of_a_line_stays_out_of_its_words() {
    let show = |text| rewrite(&format!("BT /F1 12 Tf 72 720 Td {text} ET")).unwrap();
    // Word spacing comes after the space, however many there are.
    let gap = |n| line(&format!("[(a )] TJ\n[0 {n}] TJ\n[(b)] TJ\n"));
    assert_eq!(show("6 Tw (a b) Tj"), gap(-500));
    assert_eq!(show("[(a ) -500 (b)] TJ"), gap(-500));
    assert_eq!(
        show("6 Tw (a  b) Tj"),
        line("[(a )] TJ\n[0 -500] TJ\n[( )] TJ\n[0 -500] TJ\n[(b)] TJ\n")
    );
    // LibreOffice sets half of it before the space.
    assert_eq!(
        show("[(a) -146 ( ) -149 (b)] TJ"),
        line("[(a)] TJ\n[0 -146] TJ\n[( )] TJ\n[0 -149] TJ\n[(b)] TJ\n")
    );
    assert_eq!(
        show("( a  b ) Tj"),
        line("[( a  )] TJ\n[0 0] TJ\n[(b )] TJ\n")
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
        line("[(a)] TJ\n[-278 -222] TJ\n[(b)] TJ\n")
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
    assert_eq!(starts("(a) Tj 6 5.9 Td (b) Tj"), 1);
    assert_eq!(starts("(a) Tj 6 -6.1 Td (b) Tj"), 2);
}

#[test]
fn style_changes_stand_between_words_and_end_with_the_line() {
    // The line ends with its first color, and the operators follow in their order.
    assert_eq!(
        rewrite("BT /F1 12 Tf 72 720 Td (a) Tj 1 0 0 rg 3 Ts /F1 8 Tf (b) Tj .5 g ET 1 1 m")
            .unwrap(),
        line("[(a)] TJ\n[0 0] TJ\n1 0 0 rg\n/F1 8 Tf\n3 Ts\n[(b)] TJ\n0 Ts\n0 g\n")
            + "1 0 0 rg\n.5 g\n1 1 m\n"
    );
}

/// `between` stands between `a` and `b`, which touch.
fn pieces(between: &str) -> String {
    format!(
        "BT /F1 12 Tf 72 720 Td (a) Tj ET {between} BT /F1 12 Tf 1 0 0 1 78.672 720 Tm (b) Tj ET"
    )
}

#[test]
fn a_line_goes_on_across_what_paints_nothing() {
    for (between, after) in [
        ("", ""),
        ("Q", "Q\n"),
        ("q 0 g Q", "q\n0 g\nQ\n"),
        ("q /A gs Q", "q\n/A gs\nQ\n"),
        ("q 5 0 0 5 9 9 cm Q", "q\n5 0 0 5 9 9 cm\nQ\n"),
        ("q 0 0 5 5 re W n Q", "q\n0 0 5 5 re\nW\nn\nQ\n"),
    ] {
        let written = rewrite(&pieces(between)).unwrap();
        assert_eq!(written, line("[(ab)] TJ\n") + after, "{between}");
    }
    // Tags, a color and a raised baseline stand between the words.
    assert_eq!(
        rewrite(
            "/P BMC BT /F1 12 Tf 72 720 Td (a) Tj ET EMC q /Body#20Text <</MCID 1>> BDC \
             /Cs1 cs .1 sc .2 sc BT /F1 6 Tf 78.672 724 Td (b) Tj ET EMC Q"
        )
        .unwrap(),
        "/P BMC\n".to_owned()
            + &line(
                "[(a)] TJ\n[0 0] TJ\nEMC\n/Body#20Text <</MCID 1>> BDC\n/Cs1 cs\n.2 sc\n\
                 /F1 6 Tf\n4 Ts\n[(b)] TJ\n0 Ts\n0 g\n"
            )
            + "q\n/Cs1 cs\n.1 sc\n.2 sc\nEMC\nQ\n"
    );
}

#[test]
fn what_ends_a_line() {
    let lines = |content: &str| rewrite(content).unwrap().matches("Tm").count();
    for (between, reason) in [
        ("0 0 5 5 re f", "a shape"),
        ("/X Do", "a picture"),
        ("BI /W 1 /H 1 ID \x01 EI", "an inline picture"),
        ("BX", "an operator not known to paint nothing"),
        ("/OC /M BDC", "optional content begins"),
        ("/O#43 /M BDC", "the same, spelled with an escape"),
        ("/O#4 /M BDC", "a name viewers may read either way"),
        ("EMC", "a tag closes that nothing opened"),
        ("0 0 9 9 re W n", "another clip"),
        ("0 0 5 5 re W* n", "another clip"),
        ("W n", "a clip without a path"),
        ("0 0 5 5 re", "a path under construction"),
        ("2 w", "another line width"),
        ("[3] 0 d", "another dash"),
        ("/A gs", "another graphics state"),
        ("2 0 0 2 0 0 cm", "another scale"),
        ("1 0 0 1 0 50 cm", "another place"),
    ] {
        assert_eq!(lines(&pieces(between)), 2, "{reason}: {between}");
    }
    // Optional content ends, also with an ordinary tag inside it.
    for tags in ["/OC /M BDC", "/OC /M BDC /P BMC EMC"] {
        assert_eq!(lines(&format!("{tags} {}", pieces("EMC"))), 2, "{tags}");
        let inside = format!("{tags} {} EMC", pieces("/P BMC EMC"));
        assert_eq!(lines(&inside), 1, "{tags}");
    }
    // The state the line began with joins, however it was reached.
    for (first, between, expected) in [
        ("q 0 0 9 9 re W n", "Q q 0 0 9 9 re W n", 1),
        ("q 0 0 9 9 re W n", "q 0 0 9 9 re W n", 1),
        ("2 w", "3 w 2 w", 1),
        ("q /A gs /B gs", "Q q /B gs /A gs /B gs", 1),
        ("q 1 0 0 1 5 5 cm", "Q q 1 0 0 1 5 5 cm", 1),
        // `/A` may set what `/B` set.
        ("/A gs /B gs", "/A gs", 2),
        // A soft mask is placed by the CTM.
        ("/A gs", "1 0 0 1 5 5 cm /A gs 1 0 0 1 -5 -5 cm", 2),
        // Nobody knows what other operators in a path do to it.
        ("q 0 0 9 9 re 0 g W n", "Q q 0 0 9 9 re 0 g W n", 2),
        // A viewer ignores a `Q` too many, so the scale is 4 here and not 2.
        ("2 0 0 2 0 0 cm", "Q 2 0 0 2 0 0 cm", 2),
    ] {
        let content = format!("{first} {}", pieces(between));
        assert_eq!(lines(&content), expected, "{content}");
    }
    // As macOS writes them: every piece moves the CTM.
    let moved = "q 2 0 0 2 72 720 cm BT /F1 6 Tf (a) Tj ET Q \
                 q 2 0 0 2 78.672 724 cm BT /F1 6 Tf (b) Tj ET Q";
    let written = rewrite(moved).unwrap();
    assert!(written.contains("[0 0] TJ\n2 Ts\n[(b)] TJ"), "{written}");
}

#[test]
fn a_font_size_in_the_text_matrix_joins() {
    // As Cairo and Acrobat write a superscript.
    let source = "BT /F1 1 Tf 12 0 0 12 72 720 Tm (a) Tj 6 0 0 6 78.672 724.8 Tm .1 Ts (b) Tj \
                  0 Ts 12 0 0 12 82.008 720 Tm (c) Tj ET";
    let written = rewrite(source).unwrap();
    for part in ["[(a)] TJ\n[0 0] TJ\n/F1 0.5 Tf\n", "/F1 1 Tf\n0 Ts\n[(c)]"] {
        assert!(written.contains(part), "{written}");
    }
    assert_eq!(assert_paints_the_same(source), (3 + 1, 1));
    // One matrix for every way to split a size, slanted text included.
    let slanted = "BT /F1 1 Tf 12 0 3 12 72 720 Tm (a) Tj /F1 4 Tf 2 0 .5 2 79 723 Tm (b) Tj ET";
    assert_eq!(assert_paints_the_same(slanted), (2 + 1, 1));
    for (matrix, reason) in [
        ("9 0 0 12", "narrower"),
        ("12 0 0 -12", "upside down"),
        ("12 0 3 12", "slanted"),
    ] {
        let source =
            format!("BT /F1 1 Tf 12 0 0 12 72 720 Tm (a) Tj {matrix} 78.672 720 Tm (b) Tj ET");
        assert_eq!(assert_paints_the_same(&source), (2 + 1, 2), "{reason}");
    }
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
        "BT\n/F2 10 Tf\n1 0 0 1 5 5 Tm\n[<000200030001>] TJ\n[0 -250] TJ\n[<00020003>] TJ\nET\n"
    );
}

/// What a viewer that follows the specification keeps besides the text state.
#[derive(Clone, Debug, Default, PartialEq)]
struct Model {
    colors: [Vec<String>; 2],
    clips: BTreeSet<String>,
    settings: BTreeMap<String, String>,
}

/// Everything a page paints, in order: each visible letter and each painted path or
/// picture, with the state and the open tags. Then the place, size and stretch of a letter.
type Painted = Vec<(String, [f32; 4])>;

fn painted(content: &str) -> Painted {
    struct Viewer<'c> {
        content: &'c str,
        metrics: Rc<FontMetrics>,
        model: Model,
        saved: Vec<Model>,
        tags: Vec<String>,
        path: String,
        clips: bool,
        out: Painted,
    }
    impl Viewer<'_> {
        fn paint(&mut self, what: &str, place: [f32; 4]) {
            let what = format!("{what} {:?} {:?}", self.model, self.tags);
            self.out.push((what, place));
        }
    }
    impl Walker for Viewer<'_> {
        fn op(
            &mut self,
            op: &[u8],
            _: &[Operand],
            at: Range<usize>,
            state: &mut TextState<'_>,
        ) -> bool {
            let text = self.content[at].to_owned();
            let op = std::str::from_utf8(op).unwrap();
            match op {
                "q" => self.saved.push(self.model.clone()),
                "Q" => match self.saved.pop() {
                    Some(model) => self.model = model,
                    None => state.ctm_stack.push(state.ctm),
                },
                "g" | "rg" | "cs" => self.model.colors[0] = vec![text],
                "G" | "RG" | "CS" => self.model.colors[1] = vec![text],
                "sc" | "SC" => {
                    let color = &mut self.model.colors[usize::from(op == "SC")];
                    color.truncate(1);
                    color.push(text);
                }
                "gs" => {
                    let settings = &mut self.model.settings;
                    if text == "/A gs" {
                        settings.insert("w".into(), "7 w".into());
                    }
                    settings.insert("ca".into(), text);
                }
                "w" | "d" => {
                    self.model.settings.insert(op.to_owned(), text);
                }
                "BDC" | "BMC" => self.tags.push(text),
                "EMC" => {
                    self.tags.pop();
                }
                "re" | "m" | "l" => self.path += &format!("{text} {:?}", state.ctm),
                "W" => self.clips = true,
                "Do" => self.paint(&text, [0.0; 4]),
                "n" | "f" => {
                    let path = std::mem::take(&mut self.path);
                    if op == "f" {
                        self.paint(&path, [0.0; 4]);
                    }
                    if std::mem::take(&mut self.clips) {
                        self.model.clips.insert(path);
                    }
                }
                _ => {}
            }
            true
        }

        fn show(&mut self, state: &mut TextState<'_>, s: StrRef) -> Option<f32> {
            state.font = Some(Rc::clone(&self.metrics));
            let mut pen = 0.0;
            for (code, _) in decode_string_at(&self.content.as_bytes()[s.cs..s.ce], s.kind) {
                let ([a, _, c, d, e, f], ctm) = (state.tm, state.ctm);
                let (x, y) = (e + pen * a + state.ts * c, f + state.ts * d);
                let (x, y) = (ctm[0] * x + ctm[2] * y + ctm[4], ctm[3] * y + ctm[5]);
                if code != b' ' {
                    let letter = char::from(code).to_string();
                    self.paint(&letter, [x, y, state.size * a, state.th]);
                }
                pen += state.advance(u32::from(code))?;
            }
            Some(pen)
        }
    }
    let metrics = font_metrics(HELVETICA.as_bytes(), &BTreeMap::new()).unwrap();
    let mut viewer = Viewer {
        content,
        metrics: Rc::new(metrics),
        model: Model {
            colors: [vec!["0 g".into()], vec!["0 G".into()]],
            ..Model::default()
        },
        saved: Vec::new(),
        tags: Vec::new(),
        path: String::new(),
        clips: false,
        out: Vec::new(),
    };
    let fonts = PageFonts::new();
    let mut state = TextState::new(&fonts);
    assert!(walk(content.as_bytes(), &mut state, &mut viewer));
    // The state it leaves behind counts too.
    let end = format!("end {:?} {}", state.ctm, viewer.saved.len());
    viewer.paint(&end, [0.0; 4]);
    viewer.out
}

/// Rewrite `content` and compare everything it paints. Returns the pieces painted and the
/// lines written.
fn assert_paints_the_same(content: &str) -> (usize, usize) {
    let written = rewrite(content).unwrap();
    let (before, after) = (painted(content), painted(&written));
    assert_eq!(before.len(), after.len(), "{content}\nis now\n{written}");
    for (one, two) in before.iter().zip(&after) {
        assert_eq!(one.0, two.0, "{content}\nis now\n{written}");
        for (a, b) in one.1.iter().zip(two.1) {
            assert!((a - b).abs() < 0.01, "{one:?} is now {two:?}\n{content}");
        }
    }
    (before.len(), written.matches(" Tm").count())
}

#[test]
fn no_letter_moves() {
    let content = "q .24 0 0 -.24 0 842.88 cm q 3.125 0 0 3.125 0 0 cm \
        BT /F1 16 Tf 1 0 0 -1 8 37 Tm 1.3 Tc 2.7 Tw (The parties agree that) Tj \
        20 TL (all) ' .5 .2 (words of a line) \" T* 0 Tc 0 Tw 85 Tz [(sq) 37.4 (ueezed) -900 (text)] TJ \
        100 Tz 4 Ts /F1 9 Tf (raised) Tj 0 Ts /F1 16 Tf ( and back) Tj 3 -22 TD (one) Tj \
        28.99913 0 Td (by) Tj 21.113 0 Td (one) Tj T* (end) Tj ET Q Q";
    assert_eq!(assert_paints_the_same(content).0, 70 + 1);
    // Raised, slanted and moved pieces that join.
    let content = "1 0 .2 1 9 9 cm BT /F1 12 Tf 1 0 .3 1 72 720 Tm (a) Tj 7 4 Td (b) Tj 7 -5 Td \
        /F1 9 Tf 2 Ts (c) Tj ET q 1 0 0 1 20 3 cm BT 1 0 .3 1 72 720 Tm (d) Tj ET Q";
    assert_eq!(assert_paints_the_same(content), (4 + 1, 1));
}

#[test]
fn joining_changes_nothing_that_is_painted() {
    let between: Vec<&str> = "q|q|q|Q|Q|Q|0 g|1 0 0 rg|0 G|/Cs1 cs|.5 sc|.5 SC|/A gs|/B gs|2 w|\
        [3] 0 d|/P BMC|EMC|EMC|/OC /M BDC|0 0 600 800 re W n|0 0 90 800 re W n|9 9 5 5 re|W|n|\
        9 9 5 5 re f|/X Do|1 0 0 1 3 0 cm"
        .split('|')
        .collect();
    let mut random = 1u32;
    let mut next = |below: usize| {
        random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (random >> 16) as usize % below
    };
    let (mut pieces, mut lines) = (0, 0);
    for _ in 0..3000 {
        let mut content = String::new();
        for piece in 0..8 {
            for _ in 0..next(5) {
                content += between[next(between.len())];
                content.push(' ');
            }
            let (x, y) = (72 + 12 * piece, 720 + [0, 0, 3][next(3)]);
            let size = ["10 Tf 1 0 0 1", "1 Tf 10 0 0 10", "2 Tf 3 0 0 3"][next(3)];
            content += &format!("BT /F1 {size} {x} {y} Tm (ab) Tj ET ");
        }
        lines += assert_paints_the_same(&content).1;
        pieces += 8;
    }
    assert!(lines * 3 < pieces * 2, "{lines} lines of {pieces} pieces");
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
        written.contains("[(\\002\\001)] TJ\n[0 0] TJ\n[(\\002)] TJ"),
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

#[test]
fn states_that_multiply_work_or_memory_are_refused() {
    let read = |content: String| {
        let fonts = (6, "<< /F1 5 0 R >>".to_owned());
        let content = (3, stream(&content));
        reads(vec![content, (5, HELVETICA.to_owned()), fonts], 1, SHARED)
    };
    let long = "1 ".repeat(100_000);
    // One long color space with many values, and many settings in force at once.
    assert!(!read(format!("{long} cs {}", "1 sc ".repeat(1_000_000))));
    let settings: String = (0..200_000).map(|i| format!("/G{i} gs ")).collect();
    assert!(!read(settings));
    // A long color that `Q` brings back for every other word, or at the end of every line.
    let words = "0 g (a) Tj Q (b) Tj q ".repeat(20_000);
    assert!(!read(format!("{long} rg BT /F1 9 Tf q {words} ET")));
    let lines = "(a) Tj 0 g (b) Tj Q 0 -20 Td q ".repeat(20_000);
    assert!(!read(format!("{long} rg BT /F1 9 Tf q {lines} ET")));
}
