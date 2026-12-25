// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Escaping for text the `olympus` CLI prints from an input file.
//!
//! An error message can carry bytes from the file being checked: serde's
//! unknown-field text, a shard id, a key name. Printed raw, a carriage
//! return, an ANSI escape or a bidirectional override in that text can erase
//! the `ERROR:` line and draw `OK:` or `VALID` in its place while the exit
//! code stays non-zero (deep audit M6-P2-2). Every value the CLI prints that
//! came from an input passes through [`escape`] first. The offline verifier
//! (`verifiers/rust`, its own workspace) carries the same helper.

use std::borrow::Cow;

/// Whether `c` can move the cursor, change the terminal's state or reorder
/// how the surrounding text is displayed.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// `s` with every control character (C0, DEL and C1, newlines included) and
/// every bidirectional formatting character replaced by its `\u{..}` escape.
/// Printable text, non-ASCII letters included, is left as it is, so the
/// common case borrows `s` unchanged.
pub fn escape(s: &str) -> Cow<'_, str> {
    if !s.chars().any(is_unsafe) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        if is_unsafe(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::escape;

    #[test]
    fn plain_text_is_borrowed_unchanged() {
        let s = "unknown field `shard`, expected one of `a`, `b` (é, 日本)";
        assert!(matches!(escape(s), std::borrow::Cow::Borrowed(_)));
        assert_eq!(escape(s), s);
    }

    #[test]
    fn a_fake_verdict_cannot_be_drawn() {
        // Carriage return, erase-line and a new line reading VALID.
        let hostile = "x\r\u{1b}[2KOK: VALID\nVALID";
        let shown = escape(hostile);
        assert_eq!(shown, "x\\u{d}\\u{1b}[2KOK: VALID\\u{a}VALID");
        assert!(!shown.chars().any(char::is_control));
    }

    #[test]
    fn bidirectional_overrides_and_c1_controls_are_escaped() {
        assert_eq!(escape("a\u{202E}b\u{2066}c"), "a\\u{202e}b\\u{2066}c");
        assert_eq!(escape("\u{9b}31m\u{7f}"), "\\u{9b}31m\\u{7f}");
        assert_eq!(escape("tab\there"), "tab\\u{9}here");
    }
}
